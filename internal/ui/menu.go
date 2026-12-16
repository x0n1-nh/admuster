package ui

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/x0n1-nh/admuster/internal/catalog"
	"github.com/x0n1-nh/admuster/internal/console"
)

// rich is true when a question may use the coloured screens and single keys:
// colour on, input from the console, and nothing typed ahead (text already
// waiting is an answer and is read as a line, as always).
func (p *prompter) rich() bool {
	return p.theme != nil && p.interactive && p.keys != nil && p.theme().On && p.r.Buffered() == 0
}

// shown makes text from a catalog, a definition or a campaign safe on one
// line: what does not show as itself becomes '?'.
func shown(s string) string {
	return strings.Map(func(r rune) rune {
		if catalog.Hidden(r) {
			return '?'
		}
		return r
	}, s)
}

// menuTitle is a plain title as a rule label: no leading blank line, no colon.
func menuTitle(title string) string {
	return strings.TrimSuffix(strings.TrimSpace(shown(strings.TrimSpace(title))), ":")
}

// fits tells whether a key menu of n rows (with its rule, hint and prompt)
// can be redrawn in place: the cursor cannot go above the window's top.
func fits(t console.Theme, n int) bool {
	return t.Rows == 0 || n+4 <= t.Rows-1
}

// liveFrame draws a block of lines and redraws it in place. The cursor stays
// at the end of the last line, where the prompt is.
type liveFrame struct{ drawn int }

func (f *liveFrame) show(lines []string) {
	var b strings.Builder
	if f.drawn > 1 {
		fmt.Fprintf(&b, "\x1b[%dA", f.drawn-1)
	}
	if f.drawn > 0 {
		b.WriteString("\r\x1b[J")
	}
	b.WriteString(strings.Join(lines, "\n"))
	f.drawn = len(lines)
	fmt.Print(b.String())
}

func (f *liveFrame) end() {
	if f.drawn > 0 {
		fmt.Println()
	}
}

// keyRow is one row of a menu or of the tool list.
func keyRow(t console.Theme, selected bool, n, digits int) (string, int) {
	num := fmt.Sprintf("%*d", digits, n)
	room := max(t.Width-(4+digits+1), 1)
	if selected {
		return "  " + t.Glyph("sel") + t.Badge(console.ToneAccent, num), room
	}
	return "    " + t.Paint(console.ToneAccent, num) + " ", room
}

func hint(t console.Theme, unicode, ascii string) string {
	if t.Unicode {
		return unicode
	}
	return ascii
}

// interrupted hands a Ctrl+C read as a key on to the program.
func (p *prompter) interrupted() {
	if p.interrupt != nil {
		p.interrupt()
		return
	}
	console.RaiseInterrupt()
}

// menu is choice on a console: arrows move, digits make a number, Enter takes
// it. ok is false when the console's keys could not be read; the question is
// then asked as a line.
func (p *prompter) menu(title string, options []string, def int) (int, bool) {
	if !fits(p.theme(), len(options)) {
		return 0, false
	}
	keys, err := p.keys()
	if err != nil {
		return 0, false
	}
	closed := false
	release := func() {
		if !closed {
			closed = true
			keys.Close()
		}
	}
	defer release()
	t := p.theme()
	digits := len(strconv.Itoa(len(options)))
	cur, typed, msg := def, "", ""
	var f liveFrame
	draw := func() {
		lines := []string{"", t.Rule(menuTitle(title))}
		for i, o := range options {
			lead, room := keyRow(t, i == cur, i+1, digits)
			text := console.Fit(shown(o), room, t.Glyph("ellipsis"))
			if i == cur {
				text = t.Bold(text)
			}
			lines = append(lines, lead+text)
		}
		if msg != "" {
			lines = append(lines, "  "+t.Paint(console.ToneAttention, t.Fit(msg)))
		} else {
			lines = append(lines, t.Paint(console.ToneFaint, t.Fit("  "+hint(t,
				"↑↓ move · Enter choose · or type the number",
				"Up/Down move, Enter choose, or type the number"))))
		}
		lines = append(lines, fmt.Sprintf("  Select [%d]: %s", def+1, typed))
		f.show(lines)
	}
	draw()
	for {
		k, err := keys.ReadKey()
		if err != nil {
			f.end()
			return 0, false
		}
		msg = ""
		switch k.Code {
		case console.KeyUp:
			cur = (cur + len(options) - 1) % len(options)
			typed = strconv.Itoa(cur + 1)
		case console.KeyDown:
			cur = (cur + 1) % len(options)
			typed = strconv.Itoa(cur + 1)
		case console.KeyBackspace:
			if typed != "" {
				typed = typed[:len(typed)-1]
			}
		case console.KeyRune:
			if k.Rune >= '0' && k.Rune <= '9' && len(typed) < 4 {
				typed += string(k.Rune)
				if n, err := strconv.Atoi(typed); err == nil && n >= 1 && n <= len(options) {
					cur = n - 1
				}
			}
		case console.KeyInterrupt:
			// Nothing is chosen for the operator: where the program goes on
			// after Ctrl+C (finalisation), the question comes back as a line.
			f.end()
			release() // the console's own mode before the program hears Ctrl+C
			p.interrupted()
			return 0, false
		case console.KeyEnter:
			if typed == "" {
				f.end()
				return cur, true
			}
			if n, err := strconv.Atoi(typed); err == nil && n >= 1 && n <= len(options) {
				f.end()
				return n - 1, true
			}
			typed, msg = "", "invalid selection"
		}
		draw()
	}
}

// toggleList is multiToggle on a console: Space switches the highlighted row,
// a number and Enter switch that row, a and n switch all, Enter alone confirms.
// ok is false when the console's keys could not be read.
func (p *prompter) toggleList(title string, items []toggleItem) ([]toggleItem, bool) {
	if len(items) == 0 || !fits(p.theme(), len(items)) {
		return items, false
	}
	keys, err := p.keys()
	if err != nil {
		return items, false
	}
	orig := items
	items = append([]toggleItem(nil), items...)
	closed := false
	release := func() {
		if !closed {
			closed = true
			keys.Close()
		}
	}
	defer release()
	t := p.theme()
	digits := len(strconv.Itoa(len(items)))
	cur, typed, msg := 0, "", ""
	var f liveFrame
	toggle := func(i int) {
		if items[i].Locked {
			msg = "that item is mandatory and cannot be disabled"
			return
		}
		items[i].Enabled = !items[i].Enabled
	}
	setAll := func(on bool) {
		for i := range items {
			if !items[i].Locked {
				items[i].Enabled = on
			}
		}
	}
	draw := func() {
		lines := []string{"", t.Rule(menuTitle(title))}
		for i, it := range items {
			lead, room := keyRow(t, i == cur, i+1, digits)
			mark := t.Paint(console.ToneFaint, t.Glyph("off"))
			if it.Enabled {
				mark = t.Paint(console.ToneGood, t.Glyph("on"))
			}
			lock := ""
			if it.Locked {
				lock = " (mandatory)"
			}
			room -= console.Width(t.Glyph("on")) + 1 + len(lock)
			var text string
			if it.Rich != "" {
				text = console.Fit(it.Rich, max(room, 1), t.Glyph("ellipsis"))
			} else {
				text = console.Fit(shown(it.Label), max(room, 1), t.Glyph("ellipsis"))
				if i == cur {
					text = t.Bold(text)
				}
			}
			lines = append(lines, lead+mark+" "+text+t.Paint(console.ToneInfo, lock))
		}
		if msg != "" {
			lines = append(lines, "  "+t.Paint(console.ToneAttention, t.Fit(msg)))
		} else {
			lines = append(lines, t.Paint(console.ToneFaint, t.Fit("  "+hint(t,
				"↑↓ move · Space switch · a all · n none · Enter confirm",
				"Up/Down move, Space switch, a all, n none, Enter confirm"))))
		}
		lines = append(lines, "  > "+typed)
		f.show(lines)
	}
	draw()
	for {
		k, err := keys.ReadKey()
		if err != nil {
			f.end()
			return items, false
		}
		msg = ""
		switch k.Code {
		case console.KeyUp:
			cur = (cur + len(items) - 1) % len(items)
		case console.KeyDown:
			cur = (cur + 1) % len(items)
		case console.KeySpace:
			toggle(cur)
		case console.KeyBackspace:
			if typed != "" {
				typed = typed[:len(typed)-1]
			}
		case console.KeyRune:
			switch {
			case k.Rune >= '0' && k.Rune <= '9' && len(typed) < 4:
				typed += string(k.Rune)
			case typed == "" && (k.Rune == 'a' || k.Rune == 'A'):
				setAll(true)
			case typed == "" && (k.Rune == 'n' || k.Rune == 'N'):
				setAll(false)
			default:
				msg = "invalid input"
			}
		case console.KeyInterrupt:
			f.end()
			release() // the console's own mode before the program hears Ctrl+C
			p.interrupted()
			return orig, false
		case console.KeyEnter:
			if typed == "" {
				f.end()
				return items, true
			}
			if n, err := strconv.Atoi(typed); err == nil && n >= 1 && n <= len(items) {
				cur = n - 1
				toggle(cur)
			} else {
				msg = "invalid input"
			}
			typed = ""
		}
		draw()
	}
}

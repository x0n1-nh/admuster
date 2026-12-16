package console

import (
	"fmt"
	"strings"
)

// ClearScreen moves to the top left of a cleared screen.
const ClearScreen = "\x1b[2J\x1b[H"

// Fit cuts s to width visible columns, ending with ell when cut.
func Fit(s string, width int, ell string) string { return truncateE(s, width, ell) }

// Pad fills s with spaces to width visible columns.
func Pad(s string, width int) string { return pad(s, width) }

// Width is the number of visible columns of s.
func Width(s string) int { return visibleLen(s) }

// StripEscapes removes the colour and cursor sequences of s.
func StripEscapes(s string) string {
	var b strings.Builder
	inEsc := false
	for _, r := range s {
		switch {
		case r == '\x1b':
			inEsc = true
		case inEsc:
			if r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' {
				inEsc = false
			}
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Fit cuts s to the theme's width.
func (t Theme) Fit(s string) string {
	if t.Width <= 0 {
		return s
	}
	return Fit(s, t.Width, t.Glyph("ellipsis"))
}

// Card puts lines in a box with rounded corners and a title in its top border,
// t.Width wide. Off, it gives the lines back as they are.
func (t Theme) Card(title string, tone Tone, lines []string) []string {
	if !t.On {
		return lines
	}
	w := max(t.Width, 20)
	g := t.Glyph
	head := g("h")
	if title != "" {
		head += " " + t.Bold(t.Paint(tone, Fit(title, w-6, g("ellipsis")))) + " "
	}
	out := []string{t.Paint(tone, g("tl")) + t.Paint(tone, head) + t.Paint(tone, strings.Repeat(g("h"), max(0, w-2-visibleLen(head)))+g("tr"))}
	for _, l := range lines {
		out = append(out, t.Paint(tone, g("v"))+" "+pad(Fit(l, w-4, g("ellipsis")), w-4)+" "+t.Paint(tone, g("v")))
	}
	return append(out, t.Paint(tone, g("bl")+strings.Repeat(g("h"), w-2)+g("br")))
}

// Rule is a heading followed by a thin line to the width.
func (t Theme) Rule(title string) string {
	if !t.On {
		return title
	}
	title = Fit(title, max(t.Width-4, 1), t.Glyph("ellipsis"))
	rest := max(t.Width-visibleLen(title)-1, 0)
	return t.Bold(t.Paint(ToneAccent, title)) + " " + t.Paint(ToneFaint, strings.Repeat(t.Glyph("h"), rest))
}

// Steps shows where a sequence is: the steps before current done, current
// highlighted, the rest grey. current counts from 1.
func (t Theme) Steps(names []string, current int) string {
	var parts []string
	for i, n := range names {
		label := fmt.Sprintf("%d %s", i+1, n)
		switch {
		case i+1 < current:
			parts = append(parts, t.Paint(ToneGood, t.Glyph("ok")+" "+n))
		case i+1 == current:
			parts = append(parts, t.Badge(ToneAccent, label))
		default:
			parts = append(parts, t.Paint(ToneFaint, label))
		}
	}
	return t.Fit(strings.Join(parts, t.Paint(ToneFaint, "  "+t.Glyph("arrow")+"  ")))
}

// KV is a label in grey, padded to keyWidth, then its value.
func (t Theme) KV(key, value string, keyWidth int) string {
	return t.Paint(ToneInfo, pad(key, keyWidth)) + value
}

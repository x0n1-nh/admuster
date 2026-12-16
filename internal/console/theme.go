package console

import (
	"fmt"
	"hash/fnv"
	"os"
)

// Theme is how the rich screens are drawn: on a console that redraws in place,
// with colour, and with Unicode symbols where the console's font draws them at
// the right width. Off, every helper gives its text back unchanged, so the plain
// screens keep every byte.
type Theme struct {
	On      bool
	Unicode bool
	Width   int // visible columns a line may use
	Rows    int // lines of the window; 0 when not known
}

// ThemeFor is the theme of a display: on only for the in-place display and
// without NO_COLOR, the same rule as Style.
func ThemeFor(d Display, width int) Theme {
	return Theme{On: d.Dynamic && os.Getenv("NO_COLOR") == "", Unicode: !d.ASCII, Width: width}
}

// Tone is what a piece of text means.
type Tone int

const (
	ToneText Tone = iota
	ToneAccent
	ToneGood
	ToneBad
	ToneAttention
	ToneInfo
	ToneFaint
	ToneIntegration
	ToneRunning
)

// 256-colour codes, as approved with the preview.
var toneCode = map[Tone]int{
	ToneText: 255, ToneAccent: 45, ToneGood: 78, ToneBad: 203, ToneAttention: 221,
	ToneInfo: 246, ToneFaint: 240, ToneIntegration: 141, ToneRunning: 81,
}

var (
	brandCodes = []int{27, 33, 39, 45, 51, 87, 123}
	tagCodes   = []int{75, 179, 114, 212, 80, 141}
	// BarCodes is the green gradient of the run view's progress bar.
	barCodes = []int{35, 36, 37, 43, 44, 45}
)

func fg(code int, s string) string { return fmt.Sprintf("\x1b[38;5;%dm%s\x1b[0m", code, s) }

// Paint colours s by its meaning.
func (t Theme) Paint(tone Tone, s string) string {
	if !t.On || s == "" {
		return s
	}
	return fg(toneCode[tone], s)
}

// Bold is for names and values that matter.
func (t Theme) Bold(s string) string {
	if !t.On || s == "" {
		return s
	}
	return "\x1b[1m" + s + "\x1b[22m"
}

// Badge is s on a coloured background: a state that has to be seen.
func (t Theme) Badge(tone Tone, s string) string {
	if !t.On || s == "" {
		return s
	}
	return fmt.Sprintf("\x1b[48;5;%dm\x1b[38;5;16m\x1b[1m %s \x1b[0m", toneCode[tone], s)
}

// Tag colours s with the colour of a tool, the same for the same name.
func (t Theme) Tag(name, s string) string {
	if !t.On || s == "" {
		return s
	}
	h := fnv.New32a()
	h.Write([]byte(name))
	return fg(tagCodes[h.Sum32()%uint32(len(tagCodes))], s)
}

// Gradient draws s in the brand colours, from left to right.
func (t Theme) Gradient(s string) string {
	if !t.On {
		return s
	}
	runes := []rune(s)
	if !t.Unicode || len(runes) == 0 {
		return "\x1b[1m" + t.Paint(ToneAccent, s)
	}
	var b []byte
	for i, r := range runes {
		b = append(b, fmt.Sprintf("\x1b[1;38;5;%dm%c", brandCodes[i*len(brandCodes)/len(runes)], r)...)
	}
	return string(b) + "\x1b[0m"
}

var (
	unicodeSet = map[string]string{
		"tl": "╭", "tr": "╮", "bl": "╰", "br": "╯", "h": "─", "v": "│",
		"ok": "✔", "ko": "✖", "warn": "▲", "arrow": "›", "sel": "▶", "on": "◉", "off": "○",
		"bar": "█", "barEmpty": "░", "tag": "▌", "dot": "·", "ellipsis": "…", "wait": "·",
	}
	asciiSet = map[string]string{
		"tl": "+", "tr": "+", "bl": "+", "br": "+", "h": "-", "v": "|",
		"ok": "OK", "ko": "XX", "warn": "!!", "arrow": ">", "sel": ">", "on": "[x]", "off": "[ ]",
		"bar": "#", "barEmpty": ".", "tag": "|", "dot": "-", "ellipsis": "~", "wait": ".",
	}
	unicodeSpinner = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
	asciiSpinner   = []string{"|", "/", "-", `\`}
)

// Glyph is one of the symbols of the theme, or "" for a name it does not know.
func (t Theme) Glyph(name string) string {
	if t.Unicode {
		return unicodeSet[name]
	}
	return asciiSet[name]
}

// Spinner is frame i of the running-task spinner.
func (t Theme) Spinner(i int) string {
	set := asciiSpinner
	if t.Unicode {
		set = unicodeSpinner
	}
	return set[((i%len(set))+len(set))%len(set)]
}
